# Handoff (2026-12-19, after Phase 7)

## Done
- Vision, roadmap, constitution 1.0.0, feature 1 spec, plan and tasks.
- Feature 1 phases 1 to 6: all four user stories are built.
- Phase 7: T074 to T086 are done (the CI change in T081 has not run yet). 412 tests
  (including the million-entry one) and ruff pass on the development PC.
- `/audit` was checked in a browser: HTMX filtering, paging, back, export, a bad filter,
  a phone-width screen, no console errors. Sign-in with second-factor setup, clients,
  adding a credential, users and account pages were also looked at.
- Reviews: [constitution-review.md](../specs/001-foundation/checklists/constitution-review.md)
  lists what was fixed and what is open.

## Not verified
- **T041 to T045** (Dockerfile, compose, `docs/install.md`, CI compose jobs) have never run;
  Docker's engine was not running on the development PC. A push (CI) or starting Docker
  Desktop checks them.
- **T087** (tests under Docker) and **T088** (quickstart on a clean Linux host, SC-001).
- The new parts of `docs/install.md` (certificates, upgrade, key replacement) have not been run.
  The backup and restore `pg_dump`/`pg_restore` steps were tried on local PostgreSQL only.
- No dependency vulnerability scan. Export time for a very large log was not measured.
- Nothing has been pushed.

## For the maintainer to decide
See "Open" in the review. The main one: adding an email that already has an account shows a
Client Administrator that account's name and second-factor state.

## Next
Push or start Docker, then T041 to T045, T087 and T088. After that, feature 2 (FortiManager
connector) with `/speckit-specify`.

- Every view needs `@access(...)` from `fmon.access`, or it is refused.
- Every new route goes in `ROUTES` in `tests/isolation/test_route_matrix.py`.
- Code outside a signed-in request sees no rows without a scope from `fmon.scope`.
- Templates cannot use inline scripts, styles or event handlers (Content Security Policy).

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
- The audit user filter is the actor's email (or `console`, `anonymous`). Failed sign-ins
  have actor `anonymous`; the email tried is in the target column.
- `audit.exported` is recorded on the client filtered by, so its administrators see it;
  an export without a client filter is platform-wide, visible to platform administrators only.
- The export holds entries up to the moment it was asked for.
- Added in Phase 7: security headers (`fmon/headers.py`), a limit on current-password guesses
  on `/account`, failed console commands in the audit log
  ([ADR 3](adr/0003-client-separation-in-the-database.md) records the separation design).

## Working agreements
- Commit directly to `main`
- All code written fresh; invented test data only
