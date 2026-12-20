# Handoff (2026-12-20, after the quickstart run)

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

## Verified with Docker (2026-12-20)
- CI is green on GitHub: `test`, `compose` and `compose-tests` all passed on the first push.
- T041 to T045 and T087: `docs/install.md` was followed end to end on Linux (Docker 29,
  PostgreSQL 18, Caddy 2): build, key, start, interactive `create-admin` (a second run is
  refused), browser sign-in with second-factor setup, Caddy root certificate copy, backup,
  restore onto empty volumes, upgrade, key replacement with `rotate-key` (one credential
  and one second factor re-encrypted, the app starts with only the new key), `unlock`,
  `reset-password` and `reset-mfa`. A saved credential's secret was in neither a plain
  `pg_dump` nor the container logs. Tests under Compose: 410 passed, 2 skipped.

## Quickstart run (T088, 2026-12-20)
- Every quickstart scenario passed on a clean Linux host. Clean server to first sign-in with a
  second factor took 33 seconds of machine time (SC-001). Tests under Compose: 417 passed,
  2 skipped. Details: [quickstart-run.md](../specs/001-foundation/checklists/quickstart-run.md).
- Changed: the wrong-key error now says to put back the saved key file; quickstart.md points to
  install.md for setup and mentions the temporary password a new user must change first.

## Not verified
- No dependency vulnerability scan. Export time for a very large log was not measured.

## For the maintainer to decide
See "Open" in the review. The main one: adding an email that already has an account shows a
Client Administrator that account's name and second-factor state.

## Next
Feature 2 (CVE matching) is specified in
`specs/002-cve-matching/spec.md` and planned in `plan.md` beside it (CSAF from both vendors, NVD,
CISA KEV, a new `worker` service as the only container with network) and broken into 83 tasks in `tasks.md`. Next is `/speckit-implement`, starting with phases 1 and 2 and user story 1. Shep chose to
build matching before the FortiManager connector, with a manual and spreadsheet device list that
covers every FortiGate F-series and G-series model.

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

- After the click-test (2026-12-20): archiving asks for confirmation on its own page; a
  Client Administrator cannot change or remove their own role and is not shown account
  actions they would be refused; static files that load are not recorded in the audit log;
  `/audit` says so when From is not before To.

## Working agreements
- Commit directly to `main`
- All code written fresh; invented test data only
