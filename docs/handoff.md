# Handoff (2026-12-19)

## Done
- Vision, roadmap, constitution 1.0.0, feature 1 spec, plan and tasks
- Feature 1 phases 1 to 3: setup, foundation and US1 (first-time setup and sign-in).
  145 tests and ruff pass locally. Sign-in was walked through against `runserver`.

## Not verified
- **T041 to T045** (Dockerfile, compose, `docs/install.md`, CI compose jobs) are written but
  have never run, so they are unchecked. `docker compose config` accepts the files; Docker's
  engine was not running on the development PC. A push (CI), or starting Docker Desktop,
  is what checks them.
- Nothing has been pushed.

## Next
Phase 4 (US2: clients and roles, T046 to T056) with `/speckit-implement`.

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

## To consider in the constitution review (T083)
- Whatever is typed in the sign-in email field is recorded in the audit log and in
  django-axes' warnings, so a password typed there by mistake would be kept.

## Working agreements
- Commit directly to `main`
- All code written fresh; invented test data only
