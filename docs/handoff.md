# Handoff (2026-12-19, after Phase 5)

## Done
- Vision, roadmap, constitution 1.0.0, feature 1 spec, plan and tasks
- Feature 1 phases 1 to 3: setup, foundation and US1 (first-time setup and sign-in).
  Sign-in was walked through against `runserver`.
- Feature 1 phase 4: US2 (clients and roles, T046 to T056). 299 tests and ruff pass on
  PostgreSQL 18 (re-run on the development PC before committing). The route
  matrix (`tests/isolation/test_route_matrix.py`) was checked by breaking separation on
  purpose: it failed as it should. SC-002 server time for a client plus a user is 0.16 s;
  `/clients` and `/users` were walked through over HTTP against `runserver` before Phase 5:
  nothing broken (not looked at in a browser; that is T082).
- Feature 1 phase 5: US3 (credentials, T057 to T066). 352 tests and ruff pass. The credential
  pages and `fmon rotate-key` were also run against `runserver` on a throwaway database.

## Not verified
- **T041 to T045** (Dockerfile, compose, `docs/install.md`, CI compose jobs) are written but
  have never run, so they are unchecked. `docker compose config` accepts the files; Docker's
  engine was not running on the development PC. A push (CI), or starting Docker Desktop,
  is what checks them.
- Docker's engine was still not running during Phase 5.
- Nothing has been pushed.

## Next
Phase 6 (US4: audit search and export, T067 to T073) with `/speckit-implement`.

- T067 also has to show a saved secret is not in the CSV export (left over from T057).
- Put page and change logic in services that call `fmon.clients.permissions.check`.
- Every view needs `@access(...)` from `fmon.access`, or it is refused.
- Every new route goes in `ROUTES` in `tests/isolation/test_route_matrix.py`.
- Code outside a signed-in request sees no rows without a scope from `fmon.scope`.

## Run the tests (Windows)
PostgreSQL 18 is installed. A private throwaway cluster lives in `.devdb/` on port 5433, with
its settings in `.env` (both ignored by git). Start it, then test:

```powershell
& "C:\Program Files\PostgreSQL\18\bin\pg_ctl.exe" -D .devdb\data -o "-p 5433 -c listen_addresses=127.0.0.1" -l .devdb\server.log start
```

```powershell
uv run --env-file .env pytest
```

For the web pages, set `FMON_DEBUG=1` and use `uv run --env-file .env fmon runserver`
(run `fmon migrate` first).

## Added beyond the design documents
- Audit action `auth.recovery_codes_created`; route `/` redirects to `/account`.
- `/` and `/healthz` answer `GET` and `HEAD` only (the route matrix found they took `POST`).
- `/users/<id>` takes every account change as a `POST` with an `action` field (in
  `contracts/web.md`); making and removing platform administrators is `promote` and `demote`,
  recorded as `role.granted` and `role.revoked` with `role: platform_admin` and no client.
- Nobody can disable, reset or set a temporary password on their own account from
  `/users`; they get a message instead.
- Adding a user records `user.created` platform-wide and `role.granted` on the client, so a
  Client Admin's audit view is the same whether the email was new or already existed. The
  existing-email path also hashes the password, so timing does not tell them apart.
- `permissions.allows()` answers the same question as `check()` without recording a
  refusal; templates use it to hide buttons only.

- Credential names are unique within a client ignoring case. A database trigger stops a
  credential moving to another client. Replacing can also change the username.
- Removing a client records `credential.deleted` for each credential it deletes.
- `tests/accounts/test_last_admin.py` had a race between its two threads (shared user
  objects) that failed one full run; each thread now loads its own.

## For install.md (T074)
- After `rotate-key`, restart FMON, then take the old keys out of the key file. A key file
  mounted as a Docker secret may only be re-read on restart.

## To consider in the constitution review (T083)
- Whatever is typed in the sign-in email field is recorded in the audit log and in
  django-axes' warnings, so a password typed there by mistake would be kept.
- Client names are unique across all clients, so a Client Admin renaming a client to the
  name of one they cannot see is told the name is taken. That reveals the name exists.
- Row-level security lets any member of a client change its credential rows; that Viewers
  cannot is enforced by the application only, as for roles elsewhere in the scope.

## Working agreements
- Commit directly to `main`
- All code written fresh; invented test data only
