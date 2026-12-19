# Handoff (2026-12-19, after Phase 6)

## Done
- Vision, roadmap, constitution 1.0.0, feature 1 spec, plan and tasks
- Feature 1 phases 1 to 3: setup, foundation and US1 (first-time setup and sign-in).
  Sign-in was walked through against `runserver`.
- Feature 1 phase 4: US2 (clients and roles, T046 to T056). The route matrix
  (`tests/isolation/test_route_matrix.py`) was checked by breaking separation on purpose:
  it failed as it should. SC-002 server time for a client plus a user is 0.16 s.
- Feature 1 phase 5: US3 (credentials, T057 to T066). The credential pages and
  `fmon rotate-key` were also run against `runserver` on a throwaway database.
- Feature 1 phase 6: US4 (audit search and export, T067 to T073). 390 tests and ruff pass.
  With a million entries over 100 clients every filtered search took under 0.6 s on the
  development PC, so no index migration was needed. All four user stories are built.

## Not verified
- **T041 to T045** (Dockerfile, compose, `docs/install.md`, CI compose jobs) are written but
  have never run, so they are unchecked. `docker compose config` accepts the files; Docker's
  engine was not running on the development PC (also not during phases 5 and 6). A push (CI),
  or starting Docker Desktop, is what checks them.
- `/audit` has only been tested over HTTP by the test suite, not in a browser or against
  `runserver`. That includes the HTMX filtering and paging (part of T082).
- Export time for a very large log was not measured. `docker/entrypoint.sh` now gives
  Gunicorn a 300 s timeout for it (not run).
- Nothing has been pushed.

## Next
Phase 7 (polish, T074 to T088) with `/speckit-implement`. T087 and T088 need Docker.

- Every view needs `@access(...)` from `fmon.access`, or it is refused.
- Every new route goes in `ROUTES` in `tests/isolation/test_route_matrix.py`.
- Code outside a signed-in request sees no rows without a scope from `fmon.scope`.
- T075 (Content Security Policy): `audit/list.html` loads the vendored HTMX and sets
  `htmx-config` in a meta tag; check the page still works under the policy.
- `test_search_performance.py` (marked `slow`) runs with the normal tests and adds about
  a minute; decide in T081 whether CI runs it separately.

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
- A Client Administrator does not see their own unfiltered export in the audit log (above).

## Working agreements
- Commit directly to `main`
- All code written fresh; invented test data only
