# Handoff (2026-12-19, after Phase 4)

## Done
- Vision, roadmap, constitution 1.0.0, feature 1 spec, plan and tasks
- Feature 1 phases 1 to 3: setup, foundation and US1 (first-time setup and sign-in).
  Sign-in was walked through against `runserver`.
- Feature 1 phase 4: US2 (clients and roles, T046 to T056). 299 tests and ruff pass on
  PostgreSQL 18 (re-run on the development PC before committing). The route
  matrix (`tests/isolation/test_route_matrix.py`) was checked by breaking separation on
  purpose: it failed as it should. SC-002 server time for a client plus a user is 0.16 s;
  the pages have not yet been walked through by hand against `runserver`.

## Not verified
- **T041 to T045** (Dockerfile, compose, `docs/install.md`, CI compose jobs) are written but
  have never run, so they are unchecked. `docker compose config` accepts the files; Docker's
  engine was not running on the development PC. A push (CI), or starting Docker Desktop,
  is what checks them.
- Docker's engine was still not running when Phase 4 was committed.
- Nothing has been pushed.

## Next
Run `fmon migrate` (new: `clients.0003`), walk through `/clients` and `/users` with
`runserver`, then Phase 5 (US3: credentials, T057 to T066) with `/speckit-implement`.

- Put page and change logic in services that call `fmon.clients.permissions.check`.
- Every view needs `@access(...)` from `fmon.access`, or it is refused.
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

## To consider in the constitution review (T083)
- Whatever is typed in the sign-in email field is recorded in the audit log and in
  django-axes' warnings, so a password typed there by mistake would be kept.
- Client names are unique across all clients, so a Client Admin renaming a client to the
  name of one they cannot see is told the name is taken. That reveals the name exists.
- Removing a client deletes its role assignments only; credentials follow in T064.

## Working agreements
- Commit directly to `main`
- All code written fresh; invented test data only
