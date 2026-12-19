# Tasks: Foundation

**Input**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/](contracts/), [quickstart.md](quickstart.md)

**Tests**: required for code enforcing constitution principles III (client separation), IV (encryption) and V (audit). In each phase write the tests first and see them fail.

**Rules for every task**: write all code fresh; use only invented test data (`example.com` addresses, RFC 5737 IP ranges, made-up client names); never put a secret in the repository.

**Format**: `[ID] [P?] [Story?] Description`. `[P]` = different files from its neighbours and no dependency on an unfinished task.

## What this PC needs

`uv` is already installed and downloads Python 3.13 itself, so Python needs no separate install (T001). Docker and PostgreSQL are missing.

| Need | Tasks | Install |
|---|---|---|
| Nothing extra | T001 to T007 | |
| PostgreSQL 18 | every task that runs tests: T008 onwards | `winget install --id PostgreSQL.PostgreSQL.18 -e` |
| Docker | T041, T042, T043, T044, T087, T088 | `winget install --id Docker.DockerDesktop -e` (needs WSL 2 and a restart) |

- Docker Desktop alone covers both rows: `docker run -d --name fmon-db -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=<local password> postgres:18`.
- Without Docker, the files in T041 to T044 can still be written, and CI (T045) is what builds and runs them. That needs a push, which is the maintainer's decision. Such a task stays unchecked until CI passes.
- Gunicorn and Unix sockets do not run on Windows; locally use `uv run python manage.py runserver` (over HTTP, with secure-cookie settings off only when `FMON_DEBUG=1`).

---

## Phase 1: Setup

- [X] T001 Create `pyproject.toml` (project `fmon`, `requires-python = ">=3.13,<3.14"`, license GPL-3.0-or-later; dependencies `django>=5.2,<5.3`, `psycopg[binary]`, `gunicorn`, `whitenoise`, `argon2-cffi`, `cryptography`, `pyotp`, `segno`, `django-axes`; dev group `pytest`, `pytest-django`, `ruff`; script `fmon = "fmon.cli:main"`; `[tool.ruff]` and `[tool.pytest.ini_options]` with `DJANGO_SETTINGS_MODULE = "fmon.settings"` and marker `slow`), create `.python-version` containing `3.13`, and run `uv lock` to produce `uv.lock`
- [X] T002 Create the package skeleton from plan.md: `manage.py`, `fmon/__init__.py`, `fmon/urls.py`, `fmon/wsgi.py`, `fmon/cli.py` (dispatches `fmon <command-with-hyphens>` to the Django management command with underscores), and apps `fmon/accounts/`, `fmon/clients/`, `fmon/credentials/`, `fmon/audit/`, `fmon/crypto/` (each with `__init__.py`, `apps.py`, `migrations/__init__.py`), plus `tests/isolation/`, `tests/security/`, `tests/accounts/`, `tests/clients/`, `tests/credentials/`, `tests/audit/`
- [X] T003 Write `fmon/settings.py`: all values from environment variables (`FMON_SECRET_KEY`, `FMON_HOST`, `DATABASE_URL`, `DATABASE_OWNER_URL`, `FMON_KEY_FILE`, `FMON_DEBUG` default off); `USE_TZ` with `TIME_ZONE="UTC"`; English only; Argon2 as the first password hasher; `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SAMESITE="Lax"`, `CSRF_COOKIE_SECURE`; trust `X-Forwarded-Proto` from Caddy; logging that never prints request bodies, query strings, SQL parameters or environment values
- [X] T004 [P] Add `.venv/`, `__pycache__/`, `*.pyc`, `.pytest_cache/`, `.ruff_cache/`, `secrets/`, `staticfiles/` to `.gitignore`, and create `.env.example` with every variable from T003 and empty or placeholder values only
- [X] T005 [P] Create `fmon/templates/base.html`, `fmon/templates/403.html`, `404.html`, `500.html`, `503.html` (no exception detail, no request data) and `fmon/static/fmon.css`
- [X] T006 [P] Vendor HTMX into `fmon/static/vendor/htmx.min.js` from its official release, with its license in `fmon/static/vendor/htmx.LICENSE` and the version noted there (confirm with the maintainer before downloading)
- [X] T007 Check `uv sync`, `uv run ruff check .` and `uv run ruff format --check .` pass

---

## Phase 2: Foundational (blocks every story)

**Purpose**: database roles, encryption, clients and permissions, request scope and audit writing. Recording starts with story 1, so it lives here.

### Database, test harness and CI

- [X] T008 Write `db/create_roles.sql`: create `fmon_owner` (owns the database and all tables, `CREATEDB` only when used for tests) and `fmon_app` (`NOSUPERUSER NOBYPASSRLS`, owns nothing); default privileges granting `fmon_app` select, insert, update, delete on tables `fmon_owner` creates; passwords passed as psql variables, never written in the file
- [X] T009 Write `tests/conftest.py`: create and migrate the test database as `fmon_owner`, then run tests connected as `fmon_app` so row-level security applies; fixtures that write a throwaway key file into a temporary directory and build invented users for each role and two clients; a smoke test in `tests/security/test_db_role.py` asserting the current role is not superuser, cannot bypass RLS and owns no tables
- [X] T010 Update `.github/workflows/ci.yml`: remove the `hashFiles` conditions, run `psql -f db/create_roles.sql` against the `postgres:18` service, set `DATABASE_OWNER_URL` (fmon_owner) and `DATABASE_URL` (fmon_app) with throwaway passwords, set `FMON_SECRET_KEY` to a throwaway value, and run `uv run pytest`

### Encryption (principle IV)

- [X] T011 [P] Write `tests/security/test_crypto.py`: round trip; ciphertext does not contain the plaintext; two encryptions of one value differ; decryption fails with a different client ID or record ID, a tampered byte or an unknown key ID; a key file with several keys encrypts with the first and decrypts with all; missing, empty or malformed key files raise a clear error that contains no key material
- [X] T012 Implement `fmon/crypto/keys.py` and `fmon/crypto/cipher.py`: AES-256-GCM, client ID and record ID as authenticated data (a fixed platform marker when there is no client), each value holding `ciphertext`, `nonce`, `key_id`; key read from `FMON_KEY_FILE`, never from the database or `.env`
- [X] T013 [P] Write `tests/security/test_key_check.py`: `generate-key` prints a usable key and stores nothing; `check-key` records the check value on first run, succeeds with the right key, exits non-zero with a reason and a `key.check_failed` entry with a missing or wrong key
- [X] T014 Add model `KeyCheck` (platform-wide; one encrypted known value per key ID) in `fmon/crypto/models.py` with its migration, and commands `fmon/crypto/management/commands/generate_key.py` and `check_key.py`. `generate-key` needs no database or existing key and is not audited (it stores nothing); record that exception in `specs/001-foundation/contracts/cli.md`

### Users, clients and permissions (principle III)

- [X] T015 Add model `User` in `fmon/accounts/models.py` and set `AUTH_USER_MODEL`: UUID id; `email` "required, unique ignoring case; the sign-in name"; `display_name` "required"; Argon2 password hash; `is_platform_admin`; `is_active` ("false = disabled"); `must_change_password` ("true after someone else sets the password; cleared when the user changes it"). State is `pending MFA` until a second factor is confirmed. Accounts are never deleted (the model's delete raises). Do not enable Django's admin site
- [X] T016 Add models in `fmon/clients/models.py`: `Client` (UUID; `name` "required, unique ignoring case among clients not removed"; `status` `active`, `archived` or `removed`; `created_at`) and `RoleAssignment` (`user`, `client`, `role` one of `client_admin`, `engineer`, `viewer`; "Unique on (user, client)"), with a client-scoped manager that returns nothing when no scope is given
- [X] T017 [P] Write `tests/isolation/test_permissions.py`: every cell of the permission table in data-model.md for Platform Admin, Client Admin, Engineer, Viewer and unassigned user; different roles on different clients (FR-007); archived clients are read-only; unknown actions are denied
- [X] T018 Implement `fmon/clients/permissions.py`: named actions, the data-model.md table, `check(user, action, client)` that denies by default, raises not-found (404) when the user has no access to the client and refused (403) when they have access but not the action; roles read from the database on every request
- [X] T019 [P] Write `tests/isolation/test_rls.py`: querying `clients` and `role_assignment` tables with raw SQL (app checks bypassed) returns nothing with no scope set, only permitted rows with a scope, rejects inserts and updates for other clients, and the scope is gone after the transaction ends
- [X] T020 Add a row-level security migration in `fmon/clients/migrations/` and `fmon/scope.py`, which sets `fmon.user_id`, `fmon.client_ids`, `fmon.admin_client_ids` and `fmon.platform_admin` with `set_config(..., true)`. Policies: a user may always read their own assignments (needed to build the scope); otherwise rows are limited to permitted clients; platform scope sees all. Enable but do not `FORCE` RLS (the owner runs migrations). Console commands use `fmon.scope` with platform scope

### Audit writing (principle V)

- [X] T021 [P] Write `tests/audit/test_append_only.py`: as `fmon_app` and as `fmon_owner`, update, delete and truncate of audit entries are rejected; `fmon_app` can insert with no scope set; with no scope it can select nothing; a Client Admin scope selects only entries for administered clients; entries with empty client are visible to platform scope only
- [X] T022 Add model `AuditEntry` in `fmon/audit/models.py` with fields from data-model.md (`occurred_at`; `actor_type` one of `user`, `console`, `system`, `anonymous`; `actor_id`, `actor_label`; `client_id`, `client_label` with "empty = platform-wide"; `action`; `target_type`, `target_id`, `target_label`; `outcome` one of `success`, `refused`, `failed`, `attempted`; `source_ip`, `request_id`, `details`), "No foreign keys", indexes `(occurred_at)`, `(client_id, occurred_at)`, `(actor_id, occurred_at)`, `(action, occurred_at)`; migration that revokes update and delete from `fmon_app`, adds a trigger rejecting update, delete and truncate, and adds RLS (insert always allowed; select limited to `fmon.admin_client_ids` or platform scope)
- [X] T023 [P] Write `tests/audit/test_masking.py`: values under keys such as password, secret, token, code, recovery, key, cookie, authorization and csrf are masked at any depth; nothing is masked away from the action, target or client names
- [X] T024 Implement `fmon/audit/record.py` and `fmon/audit/masking.py`: `record(action, outcome, actor, client, target, details)` with the action names from contracts/audit-events.md only, names copied into the entry, details masked before writing, a generated UUID and an insert without `RETURNING`
- [X] T025 [P] Write `tests/audit/test_request_audit.py`: every request (including static files, 404 and CSRF failures) produces a `request` entry with method, route, outcome, source IP and request ID but no body or query values; a refused or failed request rolls back its changes yet keeps its entry plus `access.denied` for refusals; if the entry cannot be written, a change is rolled back and a read returns 503 with no data; a successful `/healthz` made directly by the server (no `X-Forwarded-For`) is not recorded, while a failed one, or one arriving through Caddy, is
- [X] T026 Implement `fmon/middleware.py`, placed above WhiteNoise: one transaction per request; set the scope (T020) after authentication; write the `request` entry inside it; on 403, 404 or 5xx mark it for rollback and write the entries in a new transaction; return 503 if an entry cannot be written; take the source IP from the header Caddy sets. A response flagged `fmon_keep` is never rolled back (used by sign-in failures and lockouts so their counters survive). A refusal on a client the user cannot access has an empty `client_id`; one within an assigned client carries that client
- [X] T027 Run `uv run pytest` and both ruff checks; all Phase 2 tests pass

**Checkpoint**: scope, permissions, encryption and audit writing work without any pages.

---

## Phase 3: User Story 1 - Set up and sign in (P1) 🎯 MVP

**Goal**: install FMON, create the first administrator, sign in with a second factor.

**Independent test**: on a clean server, follow `docs/install.md`, run `create-admin`, sign in, enrol, sign out and back in; five wrong passwords are blocked and recorded.

### Tests

- [X] T028 [P] [US1] Write `tests/accounts/test_create_admin.py`: creates the platform administrator and first client, prompts for the password (reads stdin when not a terminal), never accepts it as an argument, writes entries with actor `console`; refused with a non-zero exit once any user exists; two concurrent runs create only one
- [X] T029 [P] [US1] Write `tests/accounts/test_signin.py`: password then code; a user without a confirmed second factor reaches only `/mfa/setup` and `/logout`; a used code cannot be reused; each of ten recovery codes works once; `auth.login`, `auth.login_failed`, `auth.logout`, `auth.mfa_enrolled`, `auth.mfa_failed`, `auth.recovery_code_used` and `auth.password_changed` are recorded; disabled users cannot sign in; a user with `must_change_password` can, after the second factor, reach only `/account` and `/logout` until they choose a different password; failure messages do not reveal whether an email exists
- [X] T030 [P] [US1] Write `tests/accounts/test_lockout.py` through the full middleware stack: the 5th failure blocks for 15 minutes per account and address, second-factor failures count, the block is recorded as `auth.locked`, and `unlock` clears it and records `user.unlocked`
- [X] T031 [P] [US1] Write `tests/security/test_signin_storage.py`: passwords are Argon2 hashes; the TOTP seed column is ciphertext; recovery codes are hashed; the session table holds a SHA-256 hash, not the cookie value; no password, seed, code or session key appears in captured logs, audit details or error pages; cookies are `Secure`, `HttpOnly`, `SameSite=Lax`; idle timeout 30 minutes and maximum 12 hours

### Implementation

- [X] T032 [US1] Add models in `fmon/accounts/models.py`: `SecondFactor` (`user`, one each; `secret` encrypted; `confirmed_at`; `last_used_step`) and `RecoveryCode` (`user`, `code_hash`, `used_at`), with migration
- [X] T033 [US1] Implement `fmon/accounts/sessions.py` (database session backend storing under SHA-256 of the key; 30-minute idle, 12-hour maximum; helper to end all of one user's sessions) and set `SESSION_ENGINE`
- [X] T034 [US1] Implement `fmon/accounts/mfa.py` (TOTP with `pyotp`, QR code with `segno` as inline SVG, ten single-use recovery codes shown once) and configure `django-axes` (database handler, 5 failures, 15 minutes, per account and address, client address from Caddy's header; second-factor failures counted; lockout and failure responses flagged `fmon_keep`)
- [X] T035 [US1] Implement `/login`, `/logout`, `/mfa/setup`, `/mfa/verify` in `fmon/accounts/views.py`, `fmon/accounts/urls.py` and `fmon/templates/accounts/`: changes are `POST` with CSRF; new session key after each step
- [X] T036 [US1] Implement `/account` (change own password with Django's validators, clearing `must_change_password`; a temporary password cannot be kept; new recovery codes) in `fmon/accounts/views.py` and `fmon/templates/accounts/account.html`
- [X] T037 [US1] Add `fmon/access.py`: each view declares who may use it (`anyone`, `signed_in`, `after_password`, or a permission); middleware refuses any route with no declaration any signed-in user without a confirmed second factor, and limits a user with `must_change_password` to `/account` and `/logout`. Write `tests/security/test_routes_declared.py` that fails when a URL has no declaration
- [X] T038 [US1] Implement commands `create_admin.py`, `reset_mfa.py`, `reset_password.py` and `unlock.py` in `fmon/accounts/management/commands/` per contracts/cli.md, with a test for `reset-mfa` (removes the factor, ends sessions, records `user.reset`) and `reset-password` (password prompted, never an argument; must meet Django's validators; sets `must_change_password`, ends sessions, clears a sign-in block, keeps the second factor, records `user.password_reset` without the password) in `tests/accounts/test_console.py`
- [X] T039 [US1] Implement `/healthz` in `fmon/views.py`: checks the database and the key, returns status only, no data
- [X] T040 [US1] Run `uv run pytest` and ruff; walk through sign-in locally with `runserver`

### Packaging

- [ ] T041 [US1] Write `Dockerfile` (Python 3.13 slim, `uv sync --locked --no-dev`, non-root user, `collectstatic`) and `.dockerignore` (excluding `.env`, `secrets/`, `.git`)
- [ ] T042 [US1] Write `compose.yaml` and `Caddyfile`: services `caddy`, `app`, `db` (`postgres:18`, running `db/create_roles.sql` on first start through `db/init.sh`) and one-shot `migrate` (as `fmon_owner`); Caddy to app and app to PostgreSQL over Unix sockets on shared volumes; only Caddy publishes ports 80 and 443; Caddy overwrites the client-address header; public or internal certificate by host name; key file mounted as a Docker secret from `secrets/fmon.key`; the app entrypoint runs `check-key` before Gunicorn for the web server only, not for `generate-key`
- [ ] T043 [US1] Write `compose.test.yaml` with a `test` service running `uv run pytest` against the `db` service with both roles
- [ ] T044 [US1] Write `docs/install.md` (install part): prerequisites, `.env`, database passwords, key generation, key file permissions, start, `create-admin`, first sign-in; follow it once on a clean checkout
- [ ] T045 [US1] Add job `compose` to `.github/workflows/ci.yml`: follow `docs/install.md` with throwaway values (`docker compose run --rm -T` piping the invented admin password to `create-admin`), then assert `/healthz` over HTTPS succeeds, `create-admin` again is refused, the app publishes no port, and replacing the key file makes the app refuse to start with a reason

**Checkpoint**: US1 works on its own. This is the MVP.

---

## Phase 4: User Story 2 - Separate clients and control access (P1)

**Goal**: create clients and accounts and give each user a role per client, with nothing visible across clients.

**Independent test**: create clients A and B and a Viewer on A; as that user B appears in no list or search, B's URLs give 404, and every change on A is refused and recorded.

### Tests

- [X] T046 [P] [US2] Write `tests/isolation/test_route_matrix.py`: built from the URL map, calls every route with every method as every role and as a user of another client; expects 404 for another client's records (identical to a non-existent ID) and 403 for a disallowed action; no response body contains the other client's name or IDs; the test fails if a route is not covered
- [X] T047 [P] [US2] Write `tests/clients/test_lifecycle.py`: create, rename, archive, restore, remove; name rules; archived clients hidden from normal lists and read-only; remove only by a platform administrator, only from `archived`, after typing the name; role assignments deleted, client row and audit entries kept; each `client.*` action recorded
- [X] T048 [P] [US2] Write `tests/accounts/test_user_admin.py`: create, disable, enable, reset, grant, change and revoke roles with their audit actions; a Client Admin sees only users assigned to their clients, can disable or reset only accounts whose every assignment is on clients they administer and which are not platform administrators, and gets the same response for an existing email as for a new one; disabling, resetting and revoking take effect on the user's current session; setting a temporary password follows the same Client Admin limits, keeps the second factor, forces a change at next sign-in and records `user.password_reset` without the password
- [X] T049 [P] [US2] Write `tests/accounts/test_last_admin.py`: the last active platform administrator cannot be disabled or demoted, including when two requests run at the same time

### Implementation

- [X] T050 [US2] Implement `fmon/clients/services.py`: create, rename, archive, restore, remove, each checking permission (T018) and recording its audit action; views only call services (FR-016)
- [X] T051 [US2] Implement `/clients`, `/clients/new`, `/clients/<id>`, `/clients/<id>/rename`, `/clients/<id>/archive`, `/clients/<id>/restore`, `/clients/<id>/remove` in `fmon/clients/views.py`, `fmon/clients/urls.py`, `fmon/templates/clients/`; changes are `POST` with CSRF; add the restore route to `specs/001-foundation/contracts/web.md`
- [X] T052 [US2] Add a `SECURITY DEFINER` function, owned by `fmon_owner`, in a new `fmon/clients/migrations/` file that returns only true or false: whether a user has assignments outside the current admin's clients (RLS hides those rows from a Client Admin)
- [X] T053 [US2] Implement `fmon/accounts/services.py`: create (admin sets a temporary initial password, with `must_change_password`; a Client Admin must give a role on a client they administer; for an existing email keep the account unchanged, add the role and answer the same), disable, enable, reset (removes the second factor, ends sessions), reset password (temporary password, sets `must_change_password`, ends sessions, clears a sign-in block, keeps the second factor), grant, change, revoke; last-administrator rule "enforced in one locked transaction"; audit actions `user.*` and `role.*`
- [X] T054 [US2] Implement `/users`, `/users/new`, `/users/<id>` in `fmon/accounts/views.py`, `fmon/accounts/urls.py`, `fmon/templates/accounts/users/`, with a client search and user search that only ever query scoped rows
- [X] T055 [US2] Add navigation in `fmon/templates/base.html` showing only what the user may open (the checks stay in the services)
- [X] T056 [US2] Run `uv run pytest` and ruff; time creating a client and a user with access (SC-002, under 2 minutes)

**Checkpoint**: US1 and US2 work.

---

## Phase 5: User Story 3 - Store device credentials safely (P2)

**Goal**: engineers save, replace and delete a client's credentials; secrets are write-only.

**Independent test**: with one client and an Engineer, save a credential; no page or export shows it, and a database dump and the logs do not contain it.

### Tests

- [X] T057 [P] [US3] Write `tests/security/test_secret_exposure.py`: save a distinctive invented secret, then search every table (raw dump), captured logs, audit entries, CSV export, every response and a forced error page; it appears nowhere (SC-004). Include a failed form validation: the secret field is not re-filled
- [X] T058 [P] [US3] Write `tests/credentials/test_credentials.py`: add, replace, delete per role; `name` unique within the client; `client` cannot change; `username` only for `username_password`; type limited to `username_password` or `api_token`; replace and delete keep no old ciphertext; `credential.*` recorded without the secret; a failed audit write rolls the change back
- [X] T059 [P] [US3] Write `tests/isolation/test_credential_rls.py`: raw SQL on the credential table with app checks bypassed returns and changes only permitted clients' rows; a ciphertext copied to another record or client does not decrypt
- [X] T060 [P] [US3] Write `tests/security/test_rotate_key.py`: with a new first key, `rotate-key` re-encrypts credentials and TOTP seeds and the key check value, records `key.rotated`, then works with the old key removed; a failure part-way leaves all data readable

### Implementation

- [X] T061 [US3] Add model `Credential` in `fmon/credentials/models.py`: `client` "required, cannot change"; `name` "required, unique within the client"; `type` `username_password` or `api_token`; `username` "only for `username_password`; not secret"; `secret` "encrypted (ciphertext, nonce, key ID); write-only"; `created_at`, `replaced_at`; migration with RLS policies matching T020
- [X] T062 [US3] Implement `fmon/credentials/services.py`: add, replace (overwrite), delete (remove the row), each checking permission, refusing changes on archived clients and recording its action
- [X] T063 [US3] Implement `/clients/<id>/credentials`, `/new`, `/<cid>/replace`, `/<cid>/delete` in `fmon/credentials/views.py`, `urls.py`, `fmon/templates/credentials/`: show name, type, username and dates only; password inputs never re-filled; mark secret parameters with `sensitive_post_parameters`; a `<cid>` from another client gives 404
- [X] T064 [US3] Extend client removal in `fmon/clients/services.py` to delete the client's credentials, show in the confirmation what will be deleted, and add the case to `tests/clients/test_lifecycle.py`
- [X] T065 [US3] Implement `fmon/crypto/management/commands/rotate_key.py`: platform scope, one transaction
- [X] T066 [US3] Add the credential routes to the fixtures of `tests/isolation/test_route_matrix.py`, then run `uv run pytest` and ruff

**Checkpoint**: US1 to US3 work.

---

## Phase 6: User Story 4 - Review the audit log (P2)

**Goal**: filter and export the audit log within the administrator's client access.

**Independent test**: perform known actions, find each by user, client, action and time, export them; an administrator of A sees only A.

Uses only Phase 2 and US1 to run; client and credential entries appear once US2 and US3 exist.

### Tests

- [X] T067 [P] [US4] Write `tests/audit/test_search_export.py`: each filter alone and combined; Platform Admin sees all, Client Admin only administered clients, Engineer and Viewer get 403; filtering on another client's ID reveals nothing; CSV columns exactly `occurred_at (UTC), actor, client, action, target, outcome, source_ip, request_id, details`; cells starting with `=`, `+`, `-`, `@`, tab or carriage return are neutralised; export records `audit.exported`; a saved credential's secret is not in the export (SC-004, left over from T057)
- [X] T068 [P] [US4] Write `tests/audit/test_search_performance.py` marked `slow`: insert 1,000,000 invented entries over 100 clients; each filtered search page returns in under 3 seconds (SC-006)
- [X] T069 [P] [US4] Write `tests/audit/test_coverage.py`: walk every acceptance scenario in spec.md and assert each action is found through the search (SC-005); no route changes or deletes an entry

### Implementation

- [X] T070 [US4] Implement `fmon/audit/services.py`: permission check, filters by user, client, action and time (UTC), newest first, paged without counting the whole table
- [X] T071 [US4] Implement `/audit` in `fmon/audit/views.py`, `urls.py`, `fmon/templates/audit/`, paging and filtering with HTMX over the same route and checks; filter choices list only what the administrator may see
- [X] T072 [US4] Implement `/audit/export.csv` in `fmon/audit/views.py` and `fmon/audit/export.py`: streamed, opening its own transaction and setting the scope again (the request's has ended), with formula neutralising
- [X] T073 [US4] Add indexes or query changes in a new `fmon/audit/migrations/` file only if T068 fails; add the audit routes to `tests/isolation/test_route_matrix.py`; run `uv run pytest` and ruff

**Checkpoint**: all four stories work.

---

## Phase 7: Polish and cross-cutting

- [X] T074 [P] Complete `docs/install.md`: upgrades, key backup and rotation (FR-011), database backup, lost second factor, forgotten password and lockout commands, certificates for public and private host names (FR-017)
- [X] T075 [P] Write `tests/security/test_headers.py` and set in `fmon/settings.py`: a Content Security Policy allowing only own static files, no framing, `nosniff`, referrer policy, HSTS
- [X] T076 [P] Write `tests/security/test_no_secrets_in_repo.py`: tracked files contain no key file, `.env` or private key block
- [X] T077 [P] Update `README.md` (status, how to install, how to run tests) and `CONTRIBUTING.md` (local setup with `uv`)
- [X] T078 [P] Add an `Added` entry for the foundation to `CHANGELOG.md`
- [X] T079 Review every route in `fmon/*/urls.py` against contracts/web.md and every name in contracts/audit-events.md; fix differences in code or contract
- [X] T080 Run the full test suite, including `slow`, and both ruff checks
- [X] T081 Update `.github/workflows/ci.yml` if `slow` tests need their own step or timeout
- [X] T082 Check pages in a current browser for usability and keyboard access in `fmon/templates/`
- [X] T083 Review against constitution principles III to V: no unscoped query outside console commands, no secret in logs, no change without an entry; record results in `specs/001-foundation/checklists/constitution-review.md`
- [X] T084 Run a security review of the whole diff and fix findings
- [X] T085 [P] Record any significant decision made while implementing in `docs/adr/`
- [X] T086 [P] Update `docs/handoff.md` and `docs/roadmap.md`
- [ ] T087 Run `docker compose -f compose.yaml -f compose.test.yaml run --rm test`
- [ ] T088 Run every scenario in quickstart.md on a clean Linux host or VM and time it (SC-001, under 30 minutes)

---

## Dependencies and order

- Phase 1 → Phase 2 → stories → Phase 7.
- **US1 (P1)**: needs Phase 2 only.
- **US2 (P1)**: needs Phase 2, plus US1's sign-in and `fmon/access.py` (T032 to T037) for its pages. Its tests sign users in through fixtures, so it is testable without the install packaging.
- **US3 (P2)**: needs US1's sign-in. Test clients and roles come from fixtures, so it does not need US2's pages; T064 and T066 extend US2 files.
- **US4 (P2)**: needs US1's sign-in only; T073 extends a US2 file.
- Within a story: tests, then models, services, pages.

## Parallel opportunities

| Where | Together |
|---|---|
| Setup | T004, T005, T006 |
| Foundational | test files T011, T013, T017, T019, T021, T023, T025 (each still before its own implementation) |
| US1 | T028, T029, T030, T031 |
| US2 | T046, T047, T048, T049 |
| US3 | T057, T058, T059, T060 |
| US4 | T067, T068, T069 |
| Polish | T074 to T078, T085, T086 |

After US1's sign-in, US2, US3 and US4 can proceed side by side, apart from the shared files named above. With one developer, go in order.

## Implementation strategy

1. Phases 1 and 2, then US1. Stop and validate: this is the MVP (install and sign in).
2. US2, and check separation before any sensitive data exists.
3. US3, then US4, validating each.
4. Phase 7.

Commit after each task or small group, directly to `main`.
